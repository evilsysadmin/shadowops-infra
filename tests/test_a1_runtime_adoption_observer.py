import copy
import json
from pathlib import Path
from subprocess import CompletedProcess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_runtime_adoption_observer as observer
import a1_runtime_shadow as shadow
import project_registered_backend as backend

SPEC=backend.target(observer.PROJECT,ROOT)
DESIRED=shadow.desired(ROOT)
API="a"*64
TUNNEL="b"*64
FOREIGN="c"*64
API_IMAGE="sha256:"+"d"*64
TUNNEL_IMAGE="sha256:"+"e"*64


class Inventory:
    def __init__(self,spec=SPEC,source=DESIRED["source_sha"],digest=DESIRED["image_digest"]):
        self.rows=[
            {"ID":API,"Names":"api","Labels":"com.docker.compose.project="+spec["service"]+",com.docker.compose.service=api","Ports":""},
            {"ID":TUNNEL,"Names":"tunnel","Labels":"com.docker.compose.project="+spec["service"]+",com.docker.compose.service=tunnel","Ports":""},
            {"ID":FOREIGN,"Names":"other","Labels":"com.docker.compose.project=foreign,com.docker.compose.service=api","Ports":""},
        ]
        self.port={"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":str(spec["loopback_port"])}]}
        self.bindings={API:self.port,TUNNEL:{},FOREIGN:{}}
        self.containers={}
        self.images={}
        self.calls=[]
        for role,ident,image_id,ref in [
            ("api",API,API_IMAGE,spec["image"]+"@"+digest),
            ("tunnel",TUNNEL,TUNNEL_IMAGE,backend.TUNNEL_IMAGE)]:
            self.containers[ident]={
                "id":ident,"image":image_id,"reference":ref,"running":True,"user":"65532:65532",
                "readonly":True,"privileged":False,"memory":spec[role+"_memory_mib"]*1024**2,
                "cpu":spec[role+"_cpu_millis"]*10**6,"pids":128 if role=="api" else 64,
                "security":["no-new-privileges:true"],"caps":["ALL"],"cap_add":None,
                "ports":self.bindings[ident],"mount_count":0,"network_mode":spec["network"],
                "networks":{spec["network"]:{}}, "restart":"unless-stopped",
            }
            self.images[image_id]={"id":image_id,"digests":[ref],"os":"linux","architecture":"arm64",
                                   "revision":source if role=="api" else ""}

    def run(self,args,**kwargs):
        self.calls.append(args)
        if args[1]=="ps":
            data=self.rows
        elif args[1]=="inspect" and args[5]=="{{json .HostConfig.PortBindings}}":
            data=[self.bindings[i] for i in args[6:]]
        elif args[1:4]==["inspect","--type","container"]:
            assert args[5]==observer.projection(observer.host.REGISTERED_CONTAINER_FIELDS)
            data=[self.containers[args[-1]]]
        elif args[1:4]==["inspect","--type","image"]:
            assert args[5]==observer.projection(observer.IMAGE_FIELDS)
            data=[self.images[args[-1]]]
        else:
            raise AssertionError(args)
        return CompletedProcess(args,0,"\n".join(map(json.dumps,data)),"")


def ready(project,source,**kwargs):
    return {"project":project,"source_sha":source,"ready":True}


class AdoptionTests(unittest.TestCase):
    def observe(self,inv,**kwargs):
        return observer.observe(root=ROOT,runner=inv.run,ready=kwargs.get("ready",ready))

    def test_exact_predecessor_read_only_and_no_custody_claim(self):
        inv=Inventory()
        r=self.observe(inv)
        self.assertEqual(r["runtime_projection"],"matched")
        self.assertEqual(r["writes"],0)
        self.assertFalse(r["mutation_authorized"])
        self.assertEqual(r["provenance"],"not-verified")
        self.assertEqual(r["authenticated_gameplay"],"not-verified")
        self.assertTrue(all(call[1] in ("ps","inspect") for call in inv.calls))
        self.assertTrue(all(".Config.Env" not in str(call) for call in inv.calls))
        self.assertNotIn(API_IMAGE,json.dumps(r))

    def test_generic_registered_first_receipt_and_actual_projection(self):
        from project_registered_backend_host_plan import observe_existing,runtime_projection
        from unittest.mock import Mock
        source=DESIRED["source_sha"];digest=DESIRED["image_digest"]
        for project in ("tactics-of-matthias","tactical-shadowops"):
            spec=backend.target(project,ROOT)
            inv=Inventory(spec,source,digest)
            receipt={"schema_version":1,"project":project,"environment":"staging",
                     "source_sha":source,"digest":digest,"infra_sha":"f"*40,
                     "api_ready":True,"tunnel_running":True,"publication_verified":False}
            read=Mock(return_value=receipt)
            project_runtime=lambda p,s,d,r:runtime_projection(p,s,d,r,runner=inv.run,ready=ready)
            result=observe_existing(project,source,digest,ROOT,receipt=read,projection=project_runtime)
            self.assertTrue(result["image_digest_verified"])
            self.assertTrue(result["first_receipt_verified"])
            self.assertFalse(result["first_backend_feasible"])
            self.assertFalse(result["deployment_authorized"])
            self.assertFalse(result["publication_authorized"])
            self.assertEqual(read.call_count,2)
            self.assertTrue(all(call[1] in ("ps","inspect") for call in inv.calls))
            self.assertNotIn(API_IMAGE,json.dumps(result))
            inv.images[API_IMAGE]["digests"]=[]
            with self.assertRaises(observer.AdoptionBlocked):
                observe_existing(project,source,digest,ROOT,receipt=read,projection=project_runtime)
            check=Mock()
            for bad in ({"digest":"sha256:"+"9"*64},{"source_sha":"9"*40},{"publication_verified":True},
                        {"api_ready":1},{"private":"fixture-secret"},{"infra_sha":"untrusted"}):
                read.return_value={**receipt,**bad}
                with self.assertRaises(observer.AdoptionBlocked):
                    observe_existing(project,source,digest,ROOT,receipt=read,projection=check)
            check.assert_not_called()
            read.side_effect=[receipt,{**receipt,"infra_sha":"a"*40}]
            with self.assertRaisesRegex(observer.AdoptionBlocked,"first-receipt-changed"):
                observe_existing(project,source,digest,ROOT,receipt=read,projection=check)

    def test_receipt_private_regular_single_link_and_bounded_json(self):
        import os,tempfile
        from pathlib import Path
        from project_registered_backend_host_plan import private_first_receipt
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"first-release.json"
            path.write_text('{"value":1}');path.chmod(0o600)
            def read(p=path):return private_first_receipt(p,check_parent=lambda _:None,owner=os.getuid())
            self.assertEqual(read(),{"value":1})
            path.chmod(0o644)
            with self.assertRaises(observer.AdoptionBlocked):read()
            path.chmod(0o600)
            alias=path.with_name("alias");alias.hardlink_to(path)
            with self.assertRaises(observer.AdoptionBlocked):read()
            alias.unlink();alias.symlink_to(path)
            with self.assertRaises(observer.AdoptionBlocked):read(alias)
            path.write_text('{"value":1,"value":2}')
            with self.assertRaises(observer.AdoptionBlocked):read()
            path.write_text("x"*4097)
            with self.assertRaises(observer.AdoptionBlocked):read()

    def test_wrong_digest_runtime_contract_or_stopped_predecessor(self):
        for key,value in [
            ("reference","latest"),("running",False),("privileged",True),("readonly",False),
            ("cpu",0),("memory",0),("mount_count",1),("network_mode","host"),("networks",{"foreign":{}}),
            ("ports",{}),("security",[]),("caps",[]),("cap_add",["SYS_ADMIN"])]:
            with self.subTest(key=key):
                inv=Inventory()
                inv.containers[API][key]=value
                with self.assertRaises(observer.AdoptionBlocked):
                    self.observe(inv)

    def test_image_readback_fails_closed(self):
        for key,value in [("architecture","amd64"),("revision","f"*40),("digests",[])]:
            inv=Inventory();inv.images[API_IMAGE][key]=value
            with self.assertRaisesRegex(observer.AdoptionBlocked,"predecessor-image-drift"):
                self.observe(inv)

    def test_foreign_stopped_bind_and_duplicate_refused(self):
        inv=Inventory();inv.bindings[FOREIGN]=copy.deepcopy(inv.port)
        with self.assertRaisesRegex(observer.AdoptionBlocked,"predecessor-port-collision"):
            self.observe(inv)
        inv=Inventory();inv.rows[2]["Labels"]=inv.rows[0]["Labels"]
        with self.assertRaisesRegex(observer.AdoptionBlocked,"duplicate-or-foreign-service"):
            self.observe(inv)

    def test_replacement_during_readiness_probe_is_not_adoptable(self):
        inv=Inventory()
        def drift(project,source,**kwargs):
            inv.containers[API]["running"]=False
            return ready(project,source)
        with self.assertRaises(observer.AdoptionBlocked):
            self.observe(inv,ready=drift)

if __name__=="__main__":
    unittest.main()
