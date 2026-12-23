import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from portal_staging_receipt import (
    guest, signed_in, request, Response, ReceiptBlocked, AuthReceiptTransient, HOST, ALIAS, LOGIN, COOKIE, SESSION,
)

SUBJECT = "12345678-1234-4234-8123-123456789abc"
TOKEN = "fixture.payload.signature"


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "assets").mkdir()
        self.contents = {"/": b"portal index", "/assets/main.js": b"portal bundle"}
        for path, body in self.contents.items():
            (self.root / ("index.html" if path == "/" else path[1:])).write_bytes(body)
        self.manifest = {"files": {
            "index.html": hashlib.sha256(self.contents["/"]).hexdigest(),
            "assets/main.js": hashlib.sha256(self.contents["/assets/main.js"]).hexdigest(),
            "_worker.js": "reviewed", "_headers": "reviewed",
        }}
        self.release = json.dumps(self.manifest).encode()
        (self.root / "release.json").write_bytes(self.release)
        self.cookie = COOKIE + "=" + TOKEN + "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=100"

    def guest_response(self, origin, path, method, **kwargs):
        self.assertNotIn("token", kwargs)
        self.assertIn(origin, (HOST, ALIAS))
        headers = {"Cache-Control": "no-store"}
        if origin == ALIAS:
            return Response(404, headers, b"")
        if path == "/_shadowops/session.js":
            return Response(200, headers, b"/api/universe-portal/session")
        body = LOGIN + b" /_shadowops/session.js" if path in ("/", "/index.html") and method == "GET" else b""
        return Response(401, headers, body)

    def signed_response(self, origin, path, method, **kwargs):
        self.assertEqual(origin, HOST)
        headers = {"Cache-Control": "no-store"}
        if path == SESSION:
            if method == "POST":
                self.assertEqual(json.loads(kwargs["body"]), {"token": TOKEN})
                headers["Set-Cookie"] = self.cookie
            else:
                self.assertEqual(kwargs["token"], TOKEN)
            return Response(200, headers,
                            json.dumps({"identity": "universe-portal", "subject": SUBJECT}).encode())
        self.assertEqual(kwargs["token"], TOKEN)
        return Response(200, headers, self.release if path == "/release.json" else self.contents[path])

    def test_guest_checks_canonical_and_main_alias_all_assets(self):
        self.assertEqual(guest(self.manifest, self.guest_response), 17)

    def test_guest_rejects_exposed_alias_or_asset_or_wrong_cache(self):
        for origin, path, code, cache in (
            (ALIAS, "/assets/main.js", 200, "no-store"),
            (HOST, "/assets/main.js", 200, "no-store"),
            (HOST, "/release.json", 401, "public"),
            (HOST, "/", 503, "no-store"),
        ):
            def get(o, p, m, **kw):
                if (o, p) == (origin, path):
                    return Response(code, {"Cache-Control": cache}, b"")
                return self.guest_response(o, p, m, **kw)
            with self.subTest(origin=origin, path=path, code=code):
                with self.assertRaises(ReceiptBlocked):
                    guest(self.manifest, get,pause=lambda _:None)

    def test_transient_guest_failure_rechecks_complete_matrix(self):
        calls=[]
        failed=False
        def get(origin,path,method,**kw):
            nonlocal failed
            calls.append((origin,path,method))
            if not failed and (origin,path,method)==(HOST,"/release.json","HEAD"):
                failed=True
                return Response(503,{"Cache-Control":"no-store"},b"")
            return self.guest_response(origin,path,method,**kw)
        self.assertEqual(guest(self.manifest,get,pause=lambda _:None),17)
        self.assertTrue(failed)
        self.assertEqual(len(calls),34)

    def test_old_deny_only_asset_may_take_multiple_full_observations(self):
        calls=[]
        misses=0
        def get(origin,path,method,**kw):
            nonlocal misses
            calls.append((origin,path,method))
            if (origin,path,method)==(HOST,"/assets/main.js","GET") and misses<4:
                misses+=1
                return Response(404,{"Cache-Control":"no-store","X-ShadowOps-Holding-Shell":"deny-only-v1"},b"Not found")
            return self.guest_response(origin,path,method,**kw)
        self.assertEqual(guest(self.manifest,get,pause=lambda _:None),17)
        self.assertEqual(len(calls),17*5)

    def test_potential_exposure_is_not_retried(self):
        calls=[]
        def get(origin,path,method,**kw):
            calls.append((origin,path,method))
            if (origin,path,method)==(HOST,"/assets/main.js","GET"):
                return Response(200,{"Cache-Control":"no-store"},b"should never serve")
            return self.guest_response(origin,path,method,**kw)
        with self.assertRaisesRegex(ReceiptBlocked,"Potential guest exposure"):
            guest(self.manifest,get,pause=lambda _:self.fail("never wait on exposure"))
        self.assertEqual(len(calls),17)

    def test_convergence_deadline_remains_bounded(self):
        current=[0.]
        def pause(seconds):current[0]+=seconds
        def get(origin,path,method,**kw):
            if (origin,path,method)==(HOST,"/assets/main.js","GET"):
                return Response(404,{"Cache-Control":"no-store"},b"not found")
            return self.guest_response(origin,path,method,**kw)
        with self.assertRaisesRegex(ReceiptBlocked,"within convergence budget"):
            guest(self.manifest,get,pause=pause,clock=lambda:current[0],max_wait=10)
        self.assertEqual(current[0],10)

    def test_authenticated_receipt_requires_exact_session_and_assets(self):
        self.assertEqual(signed_in(self.manifest, self.root, TOKEN, SUBJECT, self.signed_response), 5)

    def test_rejects_bad_cookie_scope_and_manifest_or_asset_bytes(self):
        for bad in (self.cookie + "; Domain=shadowops.dpdns.org",
                    self.cookie.replace("HttpOnly;", ""),
                    self.cookie.replace("Max-Age=100", "Max-Age=999")):
            with self.subTest():
                original, self.cookie = self.cookie, bad
                try:
                    with self.assertRaises(ReceiptBlocked):
                        signed_in(self.manifest, self.root, TOKEN, SUBJECT, self.signed_response)
                finally:
                    self.cookie = original
        for wrong in ("/release.json", "/assets/main.js"):
            def get(o, p, m, **kw):
                if p == wrong:
                    return Response(200, {"Cache-Control": "no-store"}, b"wrong")
                return self.signed_response(o, p, m, **kw)
            with self.assertRaises(ReceiptBlocked):
                signed_in(self.manifest, self.root, TOKEN, SUBJECT, get)

    def test_manifest_only_retries_recognized_transient_or_exact_previous(self):
        import contextlib,io
        prior=b"older manifest" * 100
        digest=hashlib.sha256(prior).hexdigest()
        for code,cache,body,anchor,transient,reason in (
            (401,"no-store",b"denied",None,True,"transient-denial"),
            (503,"no-store",b"unavailable",None,True,"transient-denial"),
            (200,"no-store",prior,digest,True,"exact-predecessor"),
            (200,"no-store",prior,None,False,"digest"),
            (200,"no-store",b"foreign",digest,False,"digest"),
            (200,"public",prior,digest,False,"cache"),
            (302,"no-store",b"redirect",digest,False,"status"),
        ):
            def get(o,p,m,**kw):
                if p=="/release.json":
                    self.assertEqual(kw["limit"],65536)
                    return Response(code,{"Cache-Control":cache},body)
                return self.signed_response(o,p,m,**kw)
            out=io.StringIO()
            with self.subTest(code=code,reason=reason),contextlib.redirect_stdout(out),self.assertRaises(ReceiptBlocked) as exc:
                signed_in(self.manifest,self.root,TOKEN,SUBJECT,get,previous_digest=anchor)
            self.assertEqual(isinstance(exc.exception,AuthReceiptTransient),transient)
            self.assertIn("reason="+reason,out.getvalue())
            self.assertNotIn(TOKEN,out.getvalue())
            self.assertNotIn("older manifest",out.getvalue())

    def test_manifest_transport_classification_is_bounded(self):
        def get(o,p,m,**kw):
            if p=="/release.json":
                exc=ReceiptBlocked("fixture secret must not escape")
                exc.transport=True
                raise exc
            return self.signed_response(o,p,m,**kw)
        with self.assertRaises(AuthReceiptTransient):
            signed_in(self.manifest,self.root,TOKEN,SUBJECT,get)

    def test_only_exact_candidate_document_at_asset_path_is_transient(self):
        import contextlib,io
        for body,transient in ((self.contents["/"],True),(b"other small body",False)):
            def get(o,p,m,**kw):
                if p=="/assets/main.js":
                    return Response(200,{"Cache-Control":"no-store"},body)
                return self.signed_response(o,p,m,**kw)
            out=io.StringIO()
            with contextlib.redirect_stdout(out),self.assertRaises(ReceiptBlocked) as exc:
                signed_in(self.manifest,self.root,TOKEN,SUBJECT,get)
            self.assertEqual(isinstance(exc.exception,AuthReceiptTransient),transient)
            self.assertIn("reason=exact-index-fallback" if transient else "reason=size",out.getvalue())

    def test_exact_prior_index_is_transient_but_equal_length_unknown_never_is(self):
        import contextlib,io
        candidate=self.contents["/"]
        prior=bytes([candidate[0]^1])+candidate[1:]
        unknown=prior[:-1]+bytes([prior[-1]^1])
        anchor=hashlib.sha256(prior).hexdigest()
        for body,known,cache,transient,reason in (
            (prior,anchor,"no-store",True,"exact-predecessor-index"),
            (prior,None,"no-store",False,"digest"),
            (unknown,anchor,"no-store",False,"digest"),
            (prior,anchor,"public",False,"cache"),
            (prior,"invalid","no-store",False,"digest"),
        ):
            def get(o,p,m,**kw):
                if p=="/":
                    return Response(200,{"Cache-Control":cache},body)
                return self.signed_response(o,p,m,**kw)
            out=io.StringIO()
            with self.subTest(reason=reason),contextlib.redirect_stdout(out),self.assertRaises(ReceiptBlocked) as exc:
                signed_in(self.manifest,self.root,TOKEN,SUBJECT,get,previous_index_digest=known)
            self.assertEqual(isinstance(exc.exception,AuthReceiptTransient),transient)
            self.assertIn("reason="+reason,out.getvalue())
        # Exact predecessor root does not authorize stale bytes at asset paths.
        def foreign(o,p,m,**kw):
            if p=="/assets/main.js":
                return Response(200,{"Cache-Control":"no-store"},prior)
            return self.signed_response(o,p,m,**kw)
        with self.assertRaises(ReceiptBlocked) as exc:
            signed_in(self.manifest,self.root,TOKEN,SUBJECT,foreign,previous_index_digest=anchor)
        self.assertNotIsInstance(exc.exception,AuthReceiptTransient)

    def test_asset_diagnostics_are_redacted_and_transient_distinguished(self):
        import contextlib,io
        def transient(o,p,m,**kw):
            if p=="/assets/main.js":
                return Response(404,{"Cache-Control":"no-store"},b"not found")
            return self.signed_response(o,p,m,**kw)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),self.assertRaises(AuthReceiptTransient):
            signed_in(self.manifest,self.root,TOKEN,SUBJECT,transient)
        log=out.getvalue()
        self.assertIn("kind=js",log)
        self.assertIn("status=404",log)
        self.assertNotIn("/assets/main.js",log)
        self.assertNotIn(TOKEN,log)
        def mixed(o,p,m,**kw):
            if p=="/":
                return Response(200,{"Cache-Control":"no-store"},b"wrong")
            return transient(o,p,m,**kw)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),self.assertRaises(ReceiptBlocked) as exc:
            signed_in(self.manifest,self.root,TOKEN,SUBJECT,mixed)
        self.assertNotIsInstance(exc.exception,AuthReceiptTransient)
        self.assertIn("kind=index",out.getvalue())
        self.assertIn("reason=size",out.getvalue())

    def test_index_html_transform_diagnosis_is_bounded_and_never_accepted(self):
        import contextlib,io
        from portal_staging_receipt import html_transform
        original=(self.root/"index.html").read_bytes()
        injected=original+b'<script src="https://static.cloudflareinsights.com/beacon.min.js"></script>'
        self.assertEqual(html_transform(self.root/"index.html",injected),"analytics-beacon")
        self.assertEqual(html_transform(self.root/"index.html",original+b"\n"),"trailing-newline")
        def changed(o,p,m,**kw):
            if p=="/":
                self.assertEqual(kw["limit"],65536)
                return Response(200,{"Cache-Control":"no-store, no-transform"},injected)
            return self.signed_response(o,p,m,**kw)
        out=io.StringIO()
        with contextlib.redirect_stdout(out),self.assertRaises(ReceiptBlocked):
            signed_in(self.manifest,self.root,TOKEN,SUBJECT,changed)
        self.assertIn("html_transform=analytics-beacon",out.getvalue())
        self.assertNotIn("static.cloudflareinsights.com",out.getvalue())
        self.assertNotIn("<script",out.getvalue())

    def test_wrong_subject_or_cross_origin_session_refused(self):
        with self.assertRaises(ReceiptBlocked):
            signed_in(self.manifest, self.root, TOKEN,
                      "22345678-1234-4234-8123-123456789abc", self.signed_response)
        with self.assertRaises(ReceiptBlocked):
            request(ALIAS, "/", "GET", token=TOKEN)
        with self.assertRaises(ReceiptBlocked):
            request("https://shadowops.dpdns.org", "/", "GET")
        with self.assertRaises(ReceiptBlocked):
            request(HOST, "//otherhost/", "GET")


if __name__ == "__main__":
    unittest.main()
