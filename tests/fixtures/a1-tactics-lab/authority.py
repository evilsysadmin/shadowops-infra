"""Ephemeral loopback-only fake authority and DNS for signed Tactics image tests.

Never used in deployed code. Private keys and credentials are generated for this
disposable CI pod, not copied from ShadowOps. No host/network routes.
"""
import base64
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

ISSUER = "https://id-staging.shadowops.dpdns.org"
HOSTNAME = "id-staging.shadowops.dpdns.org."
MONGO_HOST = "mongo.lab.mongodb.net."
MONGO_SRV = "_mongodb._tcp.lab.mongodb.net."
OWNER = "00000000-0000-4000-8000-000000000001"
OTHER = "00000000-0000-4000-8000-000000000002"
FIXTURE = Path("/fixture")
TEMP = Path("/tmp")
OUTAGE = TEMP / "tactics-test-outage"
SESSION = TEMP / "tactics-test-session.json"
CHECKPOINT = TEMP / "tactics-test-checkpoint.json"
KEY = FIXTURE / "ed25519.key"
SERVICE = (FIXTURE / "service").read_text().strip()
KEY_ID = "ci-fixture-only"
PUB = (FIXTURE / "ed25519-public").read_text().strip()

def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")

def jti(owner):
    return b64(hashlib.sha256(owner.encode()).digest()[:16])

def jwt(owner):
    now = int(time.time())
    header = b64(json.dumps({"alg":"EdDSA","typ":"JWT","kid":KEY_ID},separators=(",",":")).encode())
    body = b64(json.dumps({"iss":ISSUER,"aud":"tactics","sub":owner,"sv":1,"jti":jti(owner),
                          "iat":now,"nbf":now,"exp":now+120},separators=(",",":")).encode())
    message = (header+"."+body).encode()
    with tempfile.NamedTemporaryFile() as f:
        f.write(message); f.flush()
        signature = subprocess.check_output(["/usr/bin/openssl","pkeyutl","-sign","-rawin","-inkey",str(KEY),"-in",f.name])
    return message.decode()+"."+b64(signature)

class Identity(BaseHTTPRequestHandler):
    def log_message(self, *_): pass

    def send(self, code, payload):
        data = json.dumps(payload,separators=(",",":")).encode()
        self.send_response(code)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        if self.path != "/api/identity/jwks":
            return self.send(404,{})
        self.send(200,{"keys":[{"kty":"OKP","crv":"Ed25519","use":"sig","alg":"EdDSA","kid":KEY_ID,"x":PUB}]})

    def do_POST(self):
        if self.path != "/api/identity/freshness" or self.headers.get("Authorization")!="Bearer "+SERVICE:
            return self.send(401,{})
        if OUTAGE.exists():
            return self.send(503,{})
        try:
            n=int(self.headers.get("Content-Length","0"))
            if not 0<n<=4096: raise ValueError()
            data=json.loads(self.rfile.read(n))
            owner=data["subject"]
            assert owner in (OWNER,OTHER) and data["session_version"]==1 and data["token_jti"]==jti(owner)
        except (ValueError,KeyError,AssertionError):
            return self.send(401,{})
        self.send(200,{"issuer":ISSUER,"audience":"tactics","subject":owner,"session_version":1,
                       "token_jti":jti(owner),"checked_at":int(time.time()),"account_active":True,
                       "session_active":True,"token_active":True})

def name_wire(name):
    return b"".join(bytes([len(label)])+label.encode() for label in name.strip(".").split("."))+b"\x00"

def dns_answer(data):
    # Only the three fixed synthetic loopback names. Never forwards DNS.
    if len(data)<17 or len(data)>4096: return b""
    ident,flags,qd,_,_,_=struct.unpack("!HHHHHH",data[:12])
    if qd!=1:return b""
    pos=12;labels=[]
    while pos<len(data) and data[pos]:
        length=data[pos];pos+=1
        if length>63 or pos+length>len(data):return b""
        labels.append(data[pos:pos+length].decode("ascii").lower());pos+=length
    pos+=1
    if pos+4>len(data):return b""
    qtype,qclass=struct.unpack("!HH",data[pos:pos+4])
    question=data[12:pos+4];name=".".join(labels)+"."
    payload=b""
    if qclass==1 and qtype==1 and name in (HOSTNAME,MONGO_HOST):
        payload=b"\x7f\x00\x00\x01"
    elif qclass==1 and qtype==33 and name==MONGO_SRV:
        payload=struct.pack("!HHH",0,0,27017)+name_wire(MONGO_HOST)
    answer=b""
    if payload:
        answer=b"\xc0\x0c"+struct.pack("!HHIH",qtype,1,1,len(payload))+payload
    # NOERROR/NODATA for TXT and AAAA. Fixed loopback answers only.
    return struct.pack("!HHHHHH",ident,0x8180,1,int(bool(answer)),0,0)+question+answer

class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data,sock=self.request
        try:
            answer=dns_answer(data)
            if answer: sock.sendto(answer,self.client_address)
        except (ValueError,UnicodeError,struct.error): pass

def serve():
    dns=socketserver.ThreadingUDPServer(("127.0.0.1",53),DNS)
    threading.Thread(target=dns.serve_forever,daemon=True).start()
    http=ThreadingHTTPServer(("127.0.0.1",443),Identity)
    tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version=ssl.TLSVersion.TLSv1_2
    tls.load_cert_chain(FIXTURE/"identity.crt",FIXTURE/"identity.key")
    http.socket=tls.wrap_socket(http.socket,server_side=True)
    print("TACTICS_LAB_AUTHORITY_READY",flush=True)
    http.serve_forever()

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def request(method,path,token=None,data=None,proof=True):
    assert path.startswith("/api/")
    body=b"" if data is None else json.dumps(data,separators=(",",":")).encode()
    headers={}
    if token:
        headers["Authorization"]="Bearer "+token
        if proof:
            stamp=str(int(time.time()))
            message="\n".join(["shadowops:tactics:private-origin:v1",stamp,method,path,
                               hashlib.sha256(token.encode()).hexdigest(),hashlib.sha256(body).hexdigest()])
            headers["X-ShadowOps-Tactics-Origin"]="v1."+stamp+"."+hmac.new(SERVICE.encode(),message.encode(),hashlib.sha256).hexdigest()
    if data is not None:headers["Content-Type"]="application/json"
    req=urllib.request.Request("http://127.0.0.1:8080"+path,method=method,
                              data=body if data is not None else None,headers=headers)
    try:response=opener.open(req,timeout=12)
    except urllib.error.HTTPError as error:response=error
    with response:return response.status,json.loads(response.read(4*1024*1024))

def status(method,path,token=None,data=None,want=200,proof=True):
    code,value=request(method,path,token,data,proof)
    assert code==want, f"unexpected status {code}, expected {want}"
    return value

def check_release(source):
    assert status("GET","/api/release")["source_sha"]==source
    assert status("GET","/api/ready")["ok"] is True

def move(world,token):
    legal=world["legalActions"]
    # The fixture tests authenticated durable writes, not random initiative.
    # A committed world may legitimately have no legal moves on this turn.
    # Use its explicitly authorized wait action instead of indexing an empty
    # list. Never synthesize an unadvertised action or skip the write.
    if legal["moves"]:
        action=legal["moves"][0]
        assert action["kind"]=="move"
    else:
        assert legal["wait"] is True and isinstance(legal["memberId"],str) and legal["memberId"]
        action={"kind":"wait","memberId":legal["memberId"]}
    next_world=status("POST","/api/tactics/runs/"+world["runId"]+"/actions",token,
                      {"expectedWorldVersion":world["worldVersion"],"action":action})
    assert next_world["worldVersion"]==world["worldVersion"]+1 and next_world["state"]!=world["state"]
    return next_world

def initial(source):
    check_release(source)
    tokens={"owner":jwt(OWNER),"other":jwt(OTHER)}
    SESSION.write_text(json.dumps(tokens))
    payload={"requestId":"0123456789abcdef0123456789abcdef"}
    status("POST","/api/tactics/runs",tokens["owner"],payload,want=403,proof=False)
    first=status("POST","/api/tactics/runs",tokens["owner"],payload,want=201)
    assert first["worldVersion"]==0 and first["currentMapId"]=="archivo-sellado"
    saved=move(first,tokens["owner"])
    CHECKPOINT.write_text(json.dumps(saved))
    print("TACTICS_LAB_INITIAL_CHECKPOINT_OK")

def candidate(source):
    check_release(source)
    tokens=json.loads(SESSION.read_text()); saved=json.loads(CHECKPOINT.read_text())
    path="/api/tactics/runs/"+saved["runId"]+"/bootstrap"
    actual=status("GET",path,tokens["owner"])
    assert actual["worldVersion"]==saved["worldVersion"] and actual["state"]==saved["state"]
    status("GET",path,tokens["other"],want=404)
    status("GET",path,tokens["owner"],want=403,proof=False)
    updated=move(actual,tokens["owner"])
    CHECKPOINT.write_text(json.dumps(updated))
    print("TACTICS_LAB_CANDIDATE_NEW_CHECKPOINT_OK")
    OUTAGE.touch()
    status("GET",path,tokens["owner"],want=503)
    print("TACTICS_LAB_CANDIDATE_FRESHNESS_FAILURE_OK")

def rollback(source):
    check_release(source)
    tokens=json.loads(SESSION.read_text()); saved=json.loads(CHECKPOINT.read_text())
    OUTAGE.unlink()
    path="/api/tactics/runs/"+saved["runId"]+"/bootstrap"
    actual=status("GET",path,tokens["owner"])
    assert actual["worldVersion"]==saved["worldVersion"] and actual["state"]==saved["state"]
    status("GET",path,tokens["other"],want=404)
    status("GET",path,tokens["owner"],want=403,proof=False)
    next_world=move(actual,tokens["owner"])
    assert status("GET",path,tokens["owner"])["state"]==next_world["state"]
    print("TACTICS_LAB_ROLLBACK_SAME_SESSION_CHECKPOINT_OK")

if __name__=="__main__":
    if sys.argv==[sys.argv[0],"serve"]:
        serve()
    elif len(sys.argv)==3 and sys.argv[1] in ("initial","candidate","rollback"):
        {"initial":initial,"candidate":candidate,"rollback":rollback}[sys.argv[1]](sys.argv[2])
    else: raise SystemExit(2)
