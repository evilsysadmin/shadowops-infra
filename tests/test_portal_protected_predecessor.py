import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_protected_predecessor as prior
import portal_staging_receipt as receipt
from portal_release import EXPECTED

SHA="1"*40
TOKEN="fixture.payload.signature"
SUBJECT="12345678-1234-4234-8123-123456789abc"

class PredecessorTests(unittest.TestCase):
    def setUp(self):
        self.contents={"/":b"old html","/assets/main.js":b"old js"}
        art={}
        for kind in sorted(EXPECTED):
            payload=kind.encode()
            value=prior.digest(payload)
            path=f"/art/{kind}-{value[:12]}.glb"
            self.contents[path]=payload
            art[path]=value
        self.manifest={"build":SHA,"environment":"staging","glb_assets":art,
                       "authentication":{"provider":"shadowops-id","audience":"universe-portal","required":True},
                       "files":{("index.html" if path=="/" else path[1:]):prior.digest(data)
                                for path,data in self.contents.items()}}
        self.manifest["files"].update({"_headers":"a"*64,"_worker.js":"b"*64})
        self.calls=[]
        self.seal()
    def seal(self):
        self.raw=json.dumps(self.manifest,sort_keys=True).encode()+b"\n"
        self.message="PORTAL_PROTECTED sha256:"+prior.digest(self.raw)
    def get(self,origin,path,method,**kw):
        self.calls.append((origin,path,method,"token" in kw))
        headers={"Cache-Control":"no-store"}
        if origin==receipt.ALIAS:
            self.assertNotIn("token",kw)
            return receipt.Response(404,headers,b"")
        self.assertEqual(origin,receipt.HOST)
        if path==receipt.SESSION:
            if method=="POST":
                self.assertEqual(json.loads(kw["body"]),{"token":TOKEN})
                headers["Set-Cookie"]=receipt.COOKIE+"="+TOKEN+"; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=100"
            else:self.assertEqual(kw["token"],TOKEN)
            return receipt.Response(200,headers,json.dumps({"identity":"universe-portal","subject":SUBJECT}).encode())
        if "token" not in kw:
            if path=="/_shadowops/session.js":return receipt.Response(200,headers,b"/api/universe-portal/session")
            return receipt.Response(401,headers,receipt.LOGIN+b" /_shadowops/session.js" if path in ("/","/index.html") and method=="GET" else b"")
        self.assertEqual(kw["token"],TOKEN)
        return receipt.Response(200,headers,self.raw if path=="/release.json" else self.contents[path])
    def test_exact_protected_predecessor(self):
        result=prior.observe(SHA,self.message,TOKEN,SUBJECT,self.get)
        self.assertEqual(result,{"sha":SHA,"manifest_sha256":prior.digest(self.raw),
                                 "authenticated_checks":11,"guest_checks":41,
                                 "index_sha256":self.manifest["files"]["index.html"]})
        self.assertTrue(all(not token for host,_,_,token in self.calls if host==receipt.ALIAS))
    def test_holding_or_unanchored_predecessor_rejected_before_login(self):
        for msg in ("PORTAL_HOLDING sha256:"+"a"*64,"public",None):
            with self.assertRaises(receipt.ReceiptBlocked):
                prior.observe(SHA,msg,TOKEN,SUBJECT,self.get)
        self.assertEqual(self.calls,[])
    def test_wrong_manifest_or_source_blocks_before_assets(self):
        for sha,msg in (("2"*40,self.message),(SHA,"PORTAL_PROTECTED sha256:"+"0"*64)):
            self.calls=[]
            with self.assertRaises(receipt.ReceiptBlocked):
                prior.observe(sha,msg,TOKEN,SUBJECT,self.get)
            self.assertFalse(any(path=="/" for _,path,_,_ in self.calls))
    def test_unsafe_path_and_missing_art_rejected_even_if_digest_matches(self):
        self.manifest["files"]["assets/../escape.js"]="c"*64
        self.seal()
        with self.assertRaises(receipt.ReceiptBlocked):prior.validated_manifest(self.raw,SHA,self.message)
        del self.manifest["files"]["assets/../escape.js"]
        self.manifest["glb_assets"].pop(next(iter(self.manifest["glb_assets"])))
        self.seal()
        with self.assertRaises(receipt.ReceiptBlocked):prior.validated_manifest(self.raw,SHA,self.message)
    def test_changed_authenticated_body_never_accepted(self):
        self.contents["/"]=b"modified html"
        with self.assertRaises(receipt.ReceiptBlocked):prior.observe(SHA,self.message,TOKEN,SUBJECT,self.get)
    def test_guest_alias_exposure_never_accepted(self):
        def get(origin,path,method,**kw):
            if origin==receipt.ALIAS and path=="/assets/main.js":
                return receipt.Response(200,{"Cache-Control":"no-store"},b"public")
            return self.get(origin,path,method,**kw)
        with self.assertRaises(receipt.ReceiptBlocked):prior.observe(SHA,self.message,TOKEN,SUBJECT,get)
    def test_duplicate_keys_blocked(self):
        raw=self.raw.replace(b'"build":',b'"build":"fake","build":')
        msg="PORTAL_PROTECTED sha256:"+prior.digest(raw)
        with self.assertRaises(receipt.ReceiptBlocked):prior.validated_manifest(raw,SHA,msg)

if __name__=="__main__":unittest.main()
