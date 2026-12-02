"""Resolve only the existing staging Vault; deliver its identifier encrypted."""
import base64
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

VAULT = re.compile(r"ocid1\.vault\.[A-Za-z0-9._-]{10,200}\Z")


def encrypt_identifier(identifier, encoded_key, request_id):
    if not VAULT.fullmatch(identifier):
        raise ValueError("Invalid Vault identifier")
    if len(encoded_key) > 2048 or not re.fullmatch(r"[a-f0-9]{32}", request_id):
        raise ValueError("Invalid locator request")
    pem = base64.b64decode(encoded_key, validate=True)
    if (hashlib.sha256(pem).hexdigest()[:32] != request_id
            or not pem.startswith(b"-----BEGIN PUBLIC KEY-----\n")
            or not pem.endswith(b"-----END PUBLIC KEY-----\n")):
        raise ValueError("Invalid locator public key")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "recipient.pem"
        path.write_bytes(pem)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(path),
             "-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256"],
            input=identifier.encode("ascii"), capture_output=True, timeout=10, check=True)
    if len(result.stdout) != 512:
        raise ValueError("Expected RSA 4096 recipient")
    return result.stdout


def main():
    try:
        import oci
        from oci_control_plane import config_from_env, resolve_existing_host
        from chronicles_api_provision import resolve_vault
        config = config_from_env(oci, os.environ)
        compartment, _ = resolve_existing_host(oci, config)
        vault, _, _ = resolve_vault(oci, config, compartment)
        encrypted = encrypt_identifier(vault, os.environ["LOCATOR_PUBLIC_KEY"],
                                       os.environ["LOCATOR_REQUEST_ID"])
        Path("vault-locator.enc").write_bytes(encrypted)
        print("STAGING_VAULT_LOCATOR_ENCRYPTED")
        return 0
    except Exception:
        print("STAGING_VAULT_LOCATOR_BLOCKED")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
