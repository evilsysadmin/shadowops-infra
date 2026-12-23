import base64
import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import portal_test_session as session
from portal_staging_receipt import Response

SUB="12345678-1234-4234-8234-123456789abc"
HANDLE="A"*47
COOKIE=session.SSO_COOKIE+"="+HANDLE+"; Secure; HttpOnly; SameSite=Lax; Path=/"
HEAD={"Cache-Control":"no-store"}
def token(**overrides):
    data={"iss":session.ISSUER,"aud":"universe-portal","sub":SUB,"exp":int(time.time())+95,**overrides}
    return "a."+base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")+".c"


class TestSession(unittest.TestCase):
    def fixture(self):
        calls=[]
        def call(action,payload,*,handle=None):
            calls.append((action,payload,handle))
            if action=="login":
                return Response(204,{**HEAD,"Set-Cookie":COOKIE},b"")
            if action=="token":
                return Response(200,HEAD,json.dumps({"token":token()}).encode())
            return Response(204,HEAD,b"")
        return calls,session.Session(call=call)

    def test_existing_synthetic_session_and_current_logout(self):
        calls,active=self.fixture()
        t,subject=active.login("synthetic-fixture","test-fixture-password")
        self.assertEqual(subject,SUB)
        _,again=active.issue()
        self.assertEqual(again,SUB)
        active.logout()
        self.assertEqual([x[0] for x in calls],["login","token","token","logout"])
        self.assertEqual(calls[-1],("logout",{},HANDLE))
        with self.assertRaises(session.SessionBlocked):
            active.issue()

    def test_wrong_audience_issuer_expiry_or_subject(self):
        for override in ({"aud":"pawn-action"},{"iss":"https://other.invalid"},{"exp":0},{"sub":"wrong"}):
            with self.assertRaises(session.SessionBlocked):
                session.claims(token(**override))

    def test_cookie_without_host_only_boundary_never_issues(self):
        called=[]
        def bad(action,payload,**kwargs):
            called.append(action)
            return Response(204,{**HEAD,"Set-Cookie":COOKIE+"; Domain=shadowops.dpdns.org"},b"")
        with self.assertRaises(session.SessionBlocked):
            session.Session(call=bad).login("synthetic","fixture")
        self.assertEqual(called,["login"])


if __name__=="__main__":
    unittest.main()
