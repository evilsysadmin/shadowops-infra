#!/usr/bin/env python3
"""CI-only authenticated rehearsal of the exact signed Tactics image.

A is the admitted public digest; B is an isolated local image derived from A
with a lab-only label (same application binary and security contract). This
proves container replacement/rollback and real server save/session checks,
not a new signed game revision or live staging publication. The older real
f2ba66b candidate is deliberately excluded: it predates the private HMAC gate.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import a1_runtime_podman_pilot as pod
import a1_runtime_rootless_pilot as common

SOURCE="c8b826d3bbcfa6cd9edc86f8b7d0e40e5dc3a66d"
DIGEST="sha256:6013f5f141703d043aa0cde150d24423793ba91e113f64e387a8e53ef6c8dddf"
IMAGE="ghcr.io/evilsysadmin/tactics-api"
BUNDLE_SHA="b7c2ecdc0e4fec75819bb4febc5c868c4d4376765deba1cefa37e80fe4ac12fc"
MONGO="docker.io/library/mongo@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"
PYTHON="docker.io/library/python@sha256:281d39ff02e3b389401586134ff9e6572954687822a58055ec07a60ded4e0b7f"
FIXTURES=Path(__file__).resolve().parents[1]/"tests/fixtures/a1-tactics-lab"
DB="shadowops_tactics_staging"

def require(ok,stage):
    if not ok: raise RuntimeError(stage)

class Lab:
    def __init__(self):
        require(os.environ.get("SHADOWOPS_TACTICS_LAB")=="github-hosted-arm64","only-disposable-ci")
        self.uid=pod.verify_account()
        pod.verify_slice(self.uid)
        require(os.uname().machine=="aarch64","native-arm64-required")
        self.root=pod.HOME/("pilot-"+secrets.token_hex(10));self.root.mkdir(mode=0o700)
        self.runtime=pod.runtime_root(self.root,self.uid);self.runtime.mkdir(mode=0o700)
        for directory in ("config","cache","data","docker-config","gh-config"):
            (self.root/directory).mkdir(mode=0o700)
        (self.runtime/"tmp").mkdir(mode=0o700)
        self.base=pod.PodmanLab(self.root,self.uid)
        self.base.verify_isolation()
        self.env=self.base.env
        self.key=secrets.token_hex(6)
        self.authority="tactics-authority-"+self.key
        self.mongo="tactics-mongo-"+self.key
        self.api="tactics-api-"+self.key
        self.volume="tactics-mongo-"+self.key+"-data"
        self.copy="tactics-copy-"+self.key
        self.created=set()
        self.owned_image_ids=[]
        self.stage="init"
        self.password=secrets.token_hex(20)
        self.service="soc1_"+base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
        self.uri="mongodb+srv://fixture:"+self.password+"@lab.mongodb.net/"+DB+"?tls=true&authSource=admin&retryWrites=false&w=majority"

    def run(self,args,timeout=60,ok=True):
        result=subprocess.run(args,env=self.env,capture_output=True,text=True,timeout=timeout)
        if ok and result.returncode:
            # Only synthetic CI stderr; redact the generated fixture secrets.
            message=result.stderr.replace(self.password,"[fixture-password]").replace(self.service,"[fixture-proof]")
            print("TACTICS_LAB_FAILURE stage="+self.stage+" stderr="+message[-700:].replace("\n"," "),flush=True)
            raise RuntimeError(self.stage)
        return result

    def cli(self,*args,timeout=60,ok=True):
        return self.run([*self.base.command,*args],timeout,ok)

    def record_image(self,ref):
        iid=pod.image_id(self.cli("image","inspect","--format","{{.Id}}",ref).stdout.strip()).removeprefix("sha256:")
        if iid not in self.owned_image_ids:self.owned_image_ids.append(iid)
        return iid

    def pull(self,ref,timeout):
        self.cli("pull","--platform=linux/arm64",ref,timeout=timeout)
        return self.record_image(ref)

    def verify_image(self):
        manifest=FIXTURES/"api-manifest.json";bundle=FIXTURES/"api-bundle.json"
        require(hashlib.sha256(manifest.read_bytes()).hexdigest()==DIGEST[7:] and
                hashlib.sha256(bundle.read_bytes()).hexdigest()==BUNDLE_SHA,"exact-public-image-evidence")
        gh=common.trusted_executable("gh")
        trust=self.root/"trusted-root.jsonl"
        trust.write_text(self.run([gh,"attestation","trusted-root"],45).stdout)
        output=self.run([gh,"attestation","verify",str(manifest),"--bundle",str(bundle),"--custom-trusted-root",str(trust),
            "--repo","evilsysadmin/tactics-of-matthias","--signer-workflow","evilsysadmin/tactics-of-matthias/.github/workflows/api.yml",
            "--source-ref","refs/heads/main","--source-digest",SOURCE,"--predicate-type","https://slsa.dev/provenance/v1","--format","json"],45).stdout
        records=json.loads(output)
        found=False
        for record in records:
            verification=record["verificationResult"];cert=verification["signature"]["certificate"];statement=verification["statement"]
            if str(cert.get("sourceRepositoryIdentifier"))=="1440965182" and str(cert.get("sourceRepositoryOwnerIdentifier"))=="12677236":
                found |= statement.get("predicateType")=="https://slsa.dev/provenance/v1" and any(
                    subject.get("name")==IMAGE and subject.get("digest",{}).get("sha256")==DIGEST[7:] for subject in statement["subject"])
        require(found,"exact-source-signer-subject-unverified")
        self.ref=IMAGE+"@"+DIGEST
        self.pull(self.ref,timeout=120)
        out=self.cli("image","inspect","--format",
            '{{.Id}}|{{.Os}}/{{.Architecture}}|{{.Config.User}}|{{index .Config.Labels "org.opencontainers.image.revision"}}|{{join .RepoDigests ","}}',self.ref).stdout.strip()
        iid,*labels,digests=out.split("|")
        require(labels==["linux/arm64","65532:65532",SOURCE] and self.ref in digests.split(","),"signed-image-readback")
        self.a=pod.image_id(iid).removeprefix("sha256:")
        print("TACTICS_LAB_SIGNED_NATIVE_IMAGE_VERIFIED source_sha="+SOURCE,flush=True)

    def package(self):
        flags=["run","--rm","--image-volume=ignore","--network=none","--pull=never","--read-only","--cap-drop=ALL","--security-opt=no-new-privileges",
               "--memory=128m","--pids-limit=32","--cpus=0.25"]
        good=self.cli(*flags,self.a,"check-package")
        require("TACTICS_IMAGE_CONTENT_OK source_sha="+SOURCE in good.stderr+good.stdout,"actual-package-check")
        bad=self.cli(*flags,self.a,ok=False)
        require(bad.returncode!=0 and "invalid or absent staging runtime configuration" in bad.stderr+bad.stdout,"missing-credentials-fail-closed")
        print("TACTICS_LAB_SIGNED_PACKAGE_FAIL_CLOSED_OK",flush=True)
        # Create without an argv override; check-package is only the earlier
        # inspection command and must not become the candidate's default CMD.
        self.cli("create","--name",self.copy,"--image-volume=ignore","--network=none","--pull=never",self.a)
        self.created.add(self.copy)
        self.cli("commit","--change","LABEL io.shadowops.lab=rollback-only",self.copy,"localhost/tactics-rehearsal-b:"+self.key,timeout=90)
        self.bref="localhost/tactics-rehearsal-b:"+self.key
        self.b=self.record_image(self.bref)
        require(self.a!=self.b,"distinct-local-candidate")
        def config(iid):
            data=json.loads(self.cli("image","inspect",iid).stdout)[0]["Config"]
            env={v.split("=",1)[0]:v.split("=",1)[1] for v in data.get("Env",[]) if "=" in v}
            return {"entrypoint":data.get("Entrypoint") or [],"cmd":data.get("Cmd") or [],
                    "user":data.get("User"),"environment":{key:env.get(key) for key in
                    ("ENVIRONMENT","TACTICS_BUILD_SHA","TACTICS_CONTENT_ROOT")}}
        expected=config(self.a)
        require(expected==config(self.b) and expected["entrypoint"]==["/app/tactics-api"]
                and expected["cmd"]==[] and expected["user"]=="65532:65532","candidate-launch-contract")
        self.remove(self.copy)

    def prepare_fixture(self):
        # Only disposable CI-generated private CA, test account and dummy DNS.
        # The real game never has host files, real credentials or external routes.
        root=self.root/"fixtures";root.mkdir(mode=0o755)
        self.auth_dir=root/"authority";self.auth_dir.mkdir(mode=0o755)
        self.mongo_dir=root/"mongo";self.mongo_dir.mkdir(mode=0o755)
        self.trust_dir=root/"trust";self.trust_dir.mkdir(mode=0o755)
        openssl=common.trusted_executable("openssl")
        ca_key=root/"ca.key";ca=root/"ca.crt"
        self.run([openssl,"req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=Tactics CI only CA",
                  "-keyout",str(ca_key),"-out",str(ca)])
        for name,domain,target in (("identity","id-staging.shadowops.dpdns.org",self.auth_dir),
                                   ("mongo","mongo.lab.mongodb.net",self.mongo_dir)):
            key=target/(name+".key");cert=target/(name+".crt");csr=root/(name+".csr");ext=root/(name+".ext")
            ext.write_text("subjectAltName=DNS:"+domain+"\nextendedKeyUsage=serverAuth\n")
            self.run([openssl,"req","-newkey","rsa:2048","-nodes","-subj","/CN="+domain,"-keyout",str(key),"-out",str(csr)])
            self.run([openssl,"x509","-req","-in",str(csr),"-CA",str(ca),"-CAkey",str(ca_key),"-CAcreateserial",
                      "-days","1","-extfile",str(ext),"-out",str(cert)])
            shutil.copyfile(ca,target/"ca.crt")
        (self.mongo_dir/"server.pem").write_bytes((self.mongo_dir/"mongo.key").read_bytes()+(self.mongo_dir/"mongo.crt").read_bytes())
        self.run([openssl,"genpkey","-algorithm","ED25519","-out",str(self.auth_dir/"ed25519.key")])
        der=subprocess.check_output([openssl,"pkey","-in",str(self.auth_dir/"ed25519.key"),"-pubout","-outform","DER"],env=self.env)
        (self.auth_dir/"ed25519-public").write_text(base64.urlsafe_b64encode(der[-32:]).decode().rstrip("="))
        (self.auth_dir/"service").write_text(self.service)
        shutil.copyfile(FIXTURES/"authority.py",self.auth_dir/"authority.py")
        shutil.copyfile(ca,self.trust_dir/"ca.crt")
        self.resolver=self.trust_dir/"resolv.conf";self.resolver.write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:2\n")
        for directory in (self.auth_dir,self.mongo_dir,self.trust_dir):
            for file in directory.iterdir():file.chmod(0o644)
        ca_key.unlink()

    def add(self,name,*args):
        self.cli("run","-d","--name",name,"--image-volume=ignore","--pull=never",*args,timeout=60)
        self.created.add(name)

    def remove(self,name):
        if name in self.created:
            self.cli("rm","-f",name);self.created.remove(name)

    def wait(self,fn,stage,seconds=70):
        until=time.monotonic()+seconds
        while time.monotonic()<until:
            if fn():return
            time.sleep(.5)
        raise RuntimeError(stage)

    def exec(self,name,*args,ok=True):
        return self.cli("exec",name,*args,timeout=45,ok=ok)

    def infra(self):
        self.prepare_fixture()
        for ref in (PYTHON,MONGO):
            self.pull(ref,timeout=150)
        # One network namespace, loopback only; share it with the other
        # two containers. Custom resolver never forwards unknown names.
        self.add(self.authority,"--network=none","--read-only","--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=16m",
                 "--cap-drop=ALL","--cap-add=NET_BIND_SERVICE","--security-opt=no-new-privileges",
                 "--memory=128m","--pids-limit=32","--cpus=0.25",
                 "-v",str(self.auth_dir)+":/fixture:ro","-v",str(self.resolver)+":/etc/resolv.conf:ro",PYTHON,
                 "/usr/local/bin/python3","-I","-B","/fixture/authority.py","serve")
        self.wait(lambda:"TACTICS_LAB_AUTHORITY_READY" in self.cli("logs",self.authority).stdout,"authority-readiness")
        mode=self.cli("inspect","--format","{{.HostConfig.NetworkMode}}",self.authority).stdout.strip()
        require(mode=="none","network-none-verified")
        proof=self.exec(self.authority,"python3","-c",
            "import socket;assert socket.gethostbyname('id-staging.shadowops.dpdns.org')=='127.0.0.1';assert all(line.split()[1]!='00000000' for line in open('/proc/net/route').read().splitlines()[1:]);print('LOOPBACK_ONLY')")
        require("LOOPBACK_ONLY" in proof.stdout,"loopback-isolation")
        self.cli("volume","create",self.volume)
        self.start_mongo(False)
        self.mongo_eval('db.getSiblingDB("admin").createUser({user:"fixture",pwd:"'+self.password+'",roles:[{role:"readWrite",db:"'+DB+'"}]})')
        self.remove(self.mongo)
        self.start_mongo(True)

    def mongo_args(self,auth=False):
        args=["mongod","--dbpath","/data/db","--wiredTigerCacheSizeGB","0.25","--bind_ip","127.0.0.1",
              "--tlsMode","requireTLS","--tlsCertificateKeyFile","/fixture/server.pem","--tlsCAFile","/fixture/ca.crt",
              "--tlsAllowConnectionsWithoutCertificates"]
        if auth:args.append("--auth")
        return args

    def mongo_eval(self,expression,auth=False,ok=True):
        args=["mongosh","--quiet","--host","mongo.lab.mongodb.net","--tls","--tlsCAFile","/fixture/ca.crt","--eval",expression]
        if auth:args[1:1]=["--username","fixture","--password",self.password,"--authenticationDatabase","admin"]
        return self.exec(self.mongo,*args,ok=ok)

    def start_mongo(self,auth):
        self.add(self.mongo,"--network","container:"+self.authority,"--user=999:999",
                 "--memory=768m","--pids-limit=128","--cpus=0.5",
                 "--security-opt=no-new-privileges","--cap-drop=ALL",
                 "-v",self.volume+":/data/db:U","-v",str(self.mongo_dir)+":/fixture:ro",
                 "-v",str(self.resolver)+":/etc/resolv.conf:ro",MONGO,*self.mongo_args(auth))
        self.wait(lambda:self.mongo_eval("db.adminCommand({ping:1}).ok",auth,False).returncode==0,"mongo-tls-ready")

    def start_api(self,iid):
        self.add(self.api,"--network","container:"+self.authority,"--read-only","--cap-drop=ALL",
                "--security-opt=no-new-privileges","--memory=128m","--pids-limit=32","--cpus=0.25",
                "-v",str(self.trust_dir)+":/fixture:ro","-v",str(self.resolver)+":/etc/resolv.conf:ro",
                "-e","SSL_CERT_FILE=/fixture/ca.crt","-e","TACTICS_MONGO_URI="+self.uri,
                "-e","TACTICS_IDENTITY_FRESHNESS_CREDENTIAL="+self.service,iid)
        actual=self.cli("inspect","--format","{{.Image}}",self.api).stdout.strip()
        require(pod.image_id(actual).removeprefix("sha256:")==iid,"exact-runtime-image")
        def ready():
            state=self.cli("inspect","--format","{{.State.Status}}|{{.State.ExitCode}}",self.api).stdout.strip()
            if state.startswith("exited|"):
                output=self.cli("logs","--tail","10",self.api,ok=False)
                message=(output.stderr+output.stdout).replace(self.password,"[fixture-password]").replace(self.service,"[fixture-proof]")
                print("TACTICS_LAB_CANDIDATE_EXITED state="+state+" log="+message[-500:].replace("\n"," "),flush=True)
                raise RuntimeError("candidate-exited-before-ready")
            return self.exec(self.authority,"python3","-c",
              "import urllib.request;assert urllib.request.urlopen('http://127.0.0.1:8080/api/ready',timeout=2).status==200",ok=False).returncode==0
        self.wait(ready,"candidate-ready")

    def journey(self):
        self.stage="initial-A";self.start_api(self.a)
        first=self.exec(self.authority,"python3","-I","-B","/fixture/authority.py","initial",SOURCE)
        require(first.stdout.splitlines()==["TACTICS_LAB_INITIAL_CHECKPOINT_OK"],"initial-checkpoint-receipt")
        print(first.stdout.strip(),flush=True)
        self.remove(self.api)
        self.stage="candidate-B";self.start_api(self.b)
        candidate=self.exec(self.authority,"python3","-I","-B","/fixture/authority.py","candidate",SOURCE)
        require(candidate.stdout.splitlines()==["TACTICS_LAB_CANDIDATE_FRESHNESS_FAILURE_OK"],"candidate-failure-receipt")
        print(candidate.stdout.strip(),flush=True)
        self.remove(self.api)
        self.stage="rollback-A";self.start_api(self.a)
        result=self.exec(self.authority,"python3","-I","-B","/fixture/authority.py","rollback",SOURCE)
        require("TACTICS_LAB_ROLLBACK_SAME_SESSION_CHECKPOINT_OK" in result.stdout,"authenticated-rollback")
        print(result.stdout.strip(),flush=True)

    def cleanup(self):
        for name in (self.api,self.mongo,self.authority,self.copy):self.remove(name)
        if self.cli("volume","exists",self.volume,ok=False).returncode==0:self.cli("volume","rm",self.volume)
        containers=self.cli("ps","-aq").stdout.split()
        volumes=self.cli("volume","ls","-q").stdout.split()
        require(not containers and not volumes,"private-container-or-volume-cleanup")
        # Mongo declares /data/configdb as an image volume. All runs ignore
        # implicit image volumes; only the explicitly owned DB volume exists.
        # Remove only recorded IDs in the empty-at-start isolated graph.
        def remaining():
            return {pod.image_id(i).removeprefix("sha256:") for i in
                    self.cli("images","--no-trunc","-aq").stdout.split()}
        pending=remaining()
        require(pending <= set(self.owned_image_ids),"private-store-unowned-image")
        for iid in reversed(self.owned_image_ids):
            if iid in pending:self.cli("image","rm","--force",iid)
        require(not remaining(),"private-image-cleanup")
        shutil.rmtree(self.root);shutil.rmtree(self.runtime)

if __name__=="__main__":
    lab=Lab()
    try:
        try:
            lab.stage="signed-image";lab.verify_image()
            lab.stage="native-package";lab.package()
            lab.stage="isolated-mongo-identity";lab.infra()
            lab.journey()
        finally:
            lab.cleanup()
    except Exception as exc:
        reason=str(exc) if isinstance(exc,RuntimeError) and str(exc).replace("-","").isalnum() and len(str(exc))<80 else type(exc).__name__
        print("TACTICS_LAB_BLOCKED stage="+lab.stage+" reason="+reason,file=sys.stderr)
        raise SystemExit(1) from None
    print("TACTICS_LAB_OK signed_baseline=true lab_candidate_same_binary=true rollback=verified synthetic_auth=verified checkpoint=preserved no_live_service=true cleanup=verified",flush=True)
