import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import chronicles_central_identity_readiness as probe


class CentralIdentityReadinessTests(unittest.TestCase):
    def reader(self, path):
        if path == probe.ROUTES["ready"]:
            return 200, {"Content-Type": "text/plain; charset=utf-8"}, b"production identity ready\n"
        if path == probe.ROUTES["jwks"]:
            key = {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                   "kid": "test", "x": base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")}
            return 200, {"Content-Type": "application/json"}, json.dumps({"keys": [key]}).encode()
        raise AssertionError(path)

    def good(self, path):
        if path == probe.ROUTES["login"]:
            return (200, {"Content-Type": "text/html",
                          "Content-Security-Policy": "default-src 'none'; form-action 'self'"},
                    f'<body data-return-url="{probe.RETURN}"></body>'.encode())
        return self.reader(path)

    def test_public_green_never_authorizes_cutover(self):
        result = probe.inspect(self.good)
        self.assertEqual(result["public_surface"], "present")
        self.assertEqual(result["cutover"], "not-authorized")
        self.assertEqual(result["account_mapping"], "not-verified")

    def test_unavailable_or_other_audience_blocks(self):
        for status in (404, 503, 302, "transport"):
            result = probe.inspect(lambda path: (status, {}, b""))
            self.assertEqual(result["public_surface"], "not-ready")
        def other(path):
            status, headers, body = self.good(path)
            return status, headers, body.replace(b"chronicles.shadowops", b"bridgesquad.shadowops")
        self.assertEqual(probe.inspect(other)["login"], "invalid-login-contract")

    def test_private_key_or_cookie_rejected(self):
        def private(path):
            status, headers, body = self.good(path)
            if path == probe.ROUTES["jwks"]:
                data = json.loads(body)
                data["keys"][0]["d"] = "private"
                body = json.dumps(data).encode()
            return status, headers, body
        self.assertEqual(probe.inspect(private)["jwks"], "invalid-jwks")
        def cookie(path):
            status, headers, body = self.good(path)
            return status, dict(headers, **{"Set-Cookie": "secret"}), body
        self.assertEqual(probe.inspect(cookie)["ready"], "invalid-response")

    def test_ready_body_is_exact_runtime_contract(self):
        def wrong(path):
            status, headers, body = self.good(path)
            if path == probe.ROUTES["ready"]:
                body = b"not ready"
            return status, headers, body
        self.assertEqual(probe.inspect(wrong)["ready"], "invalid-response")

    def test_fixed_routes(self):
        with self.assertRaises(ValueError):
            probe.read_public("https://example.invalid/")
