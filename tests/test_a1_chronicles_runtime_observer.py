"""Use the common projected Docker observer, with no live socket or root."""
import json
import os
from pathlib import Path
from unittest.mock import patch
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import a1_chronicles_runtime_observer as o
import a1_component_consumer as c
import a1_component_package as p
from test_a1_component_consumer import fixture,DATA

API_ID="1"*64;TUNNEL_ID="2"*64;API_IMAGE="sha256:"+"3"*64;TUNNEL_IMAGE="sha256:"+"4"*64
RELEASE={"generation":10,"source_sha":"a"*40,"image_digest":"sha256:"+"b"*64,"contract_digest":p.digest(DATA)}


class Docker:
    def __init__(self):
        self.rows=[]
        self.containers={}
        self.images={}
        self.calls=[]
        for role,ident,image_id in ((o.API,API_ID,API_IMAGE),(o.TUNNEL,TUNNEL_ID,TUNNEL_IMAGE)):
            api=role==o.API;reference=o.IMAGE+RELEASE["image_digest"] if api else o.TUNNEL_IMAGE
            self.rows.append({"ID":ident,"Names":role,"Labels":f"com.docker.compose.project={o.PROJECT},com.docker.compose.service={role}",
                              "Ports":"127.0.0.1:18081->8080/tcp" if api else ""})
            self.containers[ident]={"id":ident,"image":image_id,"reference":reference,
                "running":True,"user":"65532:65532","readonly":True,"privileged":False,"init":True,
                "memory":(256 if api else 128)*1024**2,"cpu":(750 if api else 250)*10**6,
                "pids":128 if api else 64,"security":["no-new-privileges:true"],"caps":["ALL"],
                "cap_add":None,"ports":o.API_PORT if api else {},"mount_count":0,
                "network_mode":o.PROJECT,"restart":"unless-stopped"}
            self.images[image_id]={"id":image_id,"digests":[reference],"os":"linux","architecture":"arm64",
                                   "revision":RELEASE["source_sha"] if api else None}
    def __call__(self,args,**kwargs):
        self.calls.append(args)
        fmt=args[args.index("--format")+1]
        if args[:2]==["docker","ps"]:
            result=self.rows if fmt=="{{json .}}" else [{k:r[k] for k in ("ID","Labels")} for r in self.rows]
        elif args[:4]==["docker","inspect","--type","container"]:
            result=([self.containers[i]["ports"] for i in args[args.index("--format")+2:]]
                    if fmt=="{{json .HostConfig.PortBindings}}" else [self.containers[args[-1]]])
        elif args[:4]==["docker","inspect","--type","image"]:
            result=[self.images[args[-1]]]
        else:raise AssertionError(args)
        assert ".Config.Env" not in fmt
        return subprocess.CompletedProcess(args,0,"\n".join(json.dumps(v) for v in result)+"\n","")


class ObserveTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        path=Path(self.temp.name)/p.COMPONENT;path.mkdir(mode=0o700)
        self.store=c.Store(path,os.geteuid())
        with self.store.lock():self.store.install(*fixture(DATA))
        self.base={"project":o.PROJECT,"services":[o.API,o.TUNNEL],"digest":RELEASE["image_digest"],
                   "smoke":True,"deployedAt":"2026-12-28T18:44:53Z"}
    def tearDown(self):self.temp.cleanup()
    def observe(self,docker,**kwargs):
        return o.observe(RELEASE,slot_store=self.store,runner=docker,
                         read_receipt=kwargs.get("receipt",lambda:self.base),
                         local_ready=kwargs.get("ready",lambda _:True))
    def test_exact_projected_runtime_and_immutable_component(self):
        docker=Docker()
        self.assertEqual(self.observe(docker),RELEASE)
        self.assertTrue(all(call[1] in ("ps","inspect") for call in docker.calls))
        self.assertTrue(all(".Config.Env" not in " ".join(call) for call in docker.calls))
    def test_root_receipt_and_fixed_loopback_release(self):
        with patch.object(c,"read_file",return_value=json.dumps(self.base).encode()):
            self.assertEqual(o.receipt(),self.base)
        with patch.object(c,"read_file",return_value=json.dumps({**self.base,"deployedAt":"not-a-time"}).encode()):
            with self.assertRaises(ValueError):o.receipt()
        class Response:
            status=200
            def __init__(self,url,source):self.url=url;self.source=source
            def geturl(self):return self.url
            def read(self,limit):return json.dumps({"build":self.source}).encode()
            def __enter__(self):return self
            def __exit__(self,*args):pass
        class Opener:
            def __init__(self,source,redirect=False):self.source=source;self.redirect=redirect
            def open(self,request,timeout):
                assert request.get_method()=="GET" and request.full_url in (
                    o.ORIGIN+"/api/health",o.ORIGIN+"/api/ready",o.ORIGIN+"/api/release")
                return Response("https://other.invalid" if self.redirect else request.full_url,self.source)
        self.assertIs(o.ready(RELEASE["source_sha"],opener=Opener(RELEASE["source_sha"])),True)
        with self.assertRaises(ValueError):o.ready(RELEASE["source_sha"],opener=Opener("d"*40))
        with self.assertRaises(ValueError):o.ready(RELEASE["source_sha"],opener=Opener(RELEASE["source_sha"],True))

    def test_readonly_lock_does_not_create_or_compete_with_writer(self):
        path=Path(self.temp.name)/"lock"
        with self.assertRaises(FileNotFoundError):
            with o.readonly_lock(path,os.geteuid()):self.fail("created lock")
        self.assertFalse(path.exists())
        path.touch(mode=0o600)
        # Shared observer does not take exclusive writer lock or alter bytes.
        with o.readonly_lock(path,os.geteuid()):
            fd=os.open(path,os.O_RDONLY)
            try:
                import fcntl
                with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(fd)
        self.assertEqual(path.read_bytes(),b"")
        path.unlink();path.symlink_to("/dev/null")
        with self.assertRaises(p.Blocked):
            with o.readonly_lock(path,os.geteuid()):self.fail("followed symlink")

    def test_mismatch_and_changed_runtime_never_admitted(self):
        for mutate in (lambda d:d.images[API_IMAGE].update(digests=["foreign"]),
                       lambda d:d.images[API_IMAGE].update(revision="d"*40),
                       lambda d:d.containers[API_ID].update(reference="latest"),
                       lambda d:d.containers[TUNNEL_ID].update(privileged=True),
                       lambda d:d.containers[API_ID].update(memory=1),
                       lambda d:d.rows.append(d.rows[0])):
            d=Docker();mutate(d)
            with self.subTest(mutate=mutate),self.assertRaises(ValueError):self.observe(d)
        with self.assertRaises(ValueError):self.observe(Docker(),receipt=lambda:{**self.base,"digest":"sha256:"+"d"*64})
        d=Docker()
        def drift(_):
            d.containers[API_ID]["image"]="sha256:"+"d"*64
            d.images[d.containers[API_ID]["image"]]={**d.images[API_IMAGE],"id":d.containers[API_ID]["image"]}
            return True
        with self.assertRaises(ValueError):self.observe(d,ready=drift)

if __name__=="__main__":unittest.main()
