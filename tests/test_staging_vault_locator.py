import base64
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from staging_vault_locator import encrypt_identifier


class VaultLocatorTests(unittest.TestCase):
    def test_roundtrip_and_request_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            private = Path(directory) / "private.pem"
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt",
                            "rsa_keygen_bits:4096", "-out", str(private)],
                           capture_output=True, check=True)
            public = subprocess.check_output(["openssl", "pkey", "-in", str(private), "-pubout"])
            request = hashlib.sha256(public).hexdigest()[:32]
            encoded = base64.b64encode(public).decode()
            vault = "ocid1.vault.oc1.eu-frankfurt-1.syntheticidentifier"
            cipher = encrypt_identifier(vault, encoded, request)
            plain = subprocess.check_output(["openssl","pkeyutl","-decrypt","-inkey",str(private),
                  "-pkeyopt","rsa_padding_mode:oaep","-pkeyopt","rsa_oaep_md:sha256"], input=cipher)
            self.assertEqual(plain.decode(), vault)
            self.assertNotIn(vault.encode(), cipher)
            with self.assertRaises(ValueError):
                encrypt_identifier(vault, encoded, "0"*32)
            with self.assertRaises(ValueError):
                encrypt_identifier("not-a-vault", encoded, request)
