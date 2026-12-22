import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_identity_ready as checker

SHA="a"*40
KEY={"kid":"fixture-key","kty":"OKP","crv":"Ed25519","use":"sig","x":"a"*43}


class Fake:
    def __init__(self):
        self.release={"environment":"staging","service":"shadowops-identity","source_sha":SHA}
        self.login='<body data-return-url="'+checker.CALLBACK+'">'
        self.keys={"keys":[KEY.copy()]}
        self.calls=[]
        self.change=False
    def read(self,url,*,body):
        self.calls.append(url)
        assert url.startswith(checker.ISSUER) and body
        if url.endswith("/api/identity/release"):
            if self.change and self.calls.count(url)>1:self.release["source_sha"]="b"*40
            return 200,json.dumps(self.release).encode()
        if url.endswith("/login?app=universe-portal"):
            return 200,self.login.encode()
        if url.endswith("/api/identity/jwks"):
            return 200,json.dumps(self.keys).encode()
        raise AssertionError(url)


class IdentityReadyTests(unittest.TestCase):
    def test_exact_live_revision_callback_and_public_keys(self):
        f=Fake()
        result=checker.ready(SHA,read=f.read)
        self.assertEqual(result["source_sha"],SHA)
        self.assertFalse(result["publication_authorized"])
        self.assertEqual(result["authenticated_session"],"not-tested")
        self.assertEqual(len(f.calls),4)

    def test_same_prefix_but_incorrect_callback_is_not_ready(self):
        for login in ('<body data-return-url="'+checker.CALLBACK+'.evil">',
                      '<body><p>'+checker.CALLBACK+'</p>',
                      '<body data-return-url="'+checker.CALLBACK+'"><body>',
                      '<body data-return-url="'+checker.CALLBACK+'" data-return-url="https://evil">'):
            fake=Fake();fake.login=login
            with self.assertRaises(checker.IdentityNotReady):checker.ready(SHA,read=fake.read)

    def test_live_revision_mismatch_or_change_blocks(self):
        fake=Fake();fake.release["source_sha"]="b"*40
        with self.assertRaises(checker.IdentityNotReady):checker.ready(SHA,read=fake.read)
        fake=Fake();fake.change=True
        with self.assertRaises(checker.IdentityNotReady):checker.ready(SHA,read=fake.read)

    def test_missing_or_private_key_and_redirect_denied(self):
        for keys in ({"keys":[]},{"keys":[{**KEY,"d":"fixture-private"}]},
                     {"keys":[{**KEY,"crv":"X25519"}]}):
            fake=Fake();fake.keys=keys
            with self.assertRaises(checker.IdentityNotReady):checker.ready(SHA,read=fake.read)
        def unavailable(url,*,body):return 302,b""
        with self.assertRaises(checker.IdentityNotReady):checker.ready(SHA,read=unavailable)

    def test_expected_sha_required(self):
        with self.assertRaises(checker.IdentityNotReady):
            checker.ready("main",read=lambda *_:self.fail("must not probe"))


if __name__ == "__main__":
    unittest.main()
