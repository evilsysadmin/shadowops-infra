"""Fixed host-side custody and immutable ARM64 image pull for first deployment.

No provider write, registry login, caller Vault ID, arbitrary secret/image
selection, or credential output. Invoked only by the installed root operator.
"""
from __future__ import annotations

import base64
import hmac
import json
from pathlib import Path
import re
import stat
import subprocess

import project_registered_backend as backend
import project_registered_backend_host_plan as host
from project_registered_backend_snapshot import SnapshotBlocked, require

LOCATOR = Path("/var/lib/shadowops/identity-staging/backup-vault")
OCI_PYTHON = Path("/opt/shadowops/oci-venv/bin/python")
VAULT = re.compile(r"ocid1\.vault\.oc1\.eu-frankfurt-1\.[A-Za-z0-9._-]{10,180}\Z")
SECRET = re.compile(r"shadowops-[a-z][a-z0-9-]{1,39}-staging-runtime-env\Z")
MAX_BUNDLE = 32768
OCI_READER = r"""
import os, oci
signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
client = oci.secrets.SecretsClient(config={}, signer=signer)
bundle = client.get_secret_bundle_by_name(
    secret_name=os.environ["SHADOWOPS_SECRET_NAME"],
    vault_id=os.environ["SHADOWOPS_VAULT_ID"],
    stage="CURRENT"
).data
print(bundle.secret_bundle_content.content, end="")
"""


def trusted_path(path, *, mode=None, directory=False):
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                "untrusted-custody-path")
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    require(kind(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022
            and (directory or info.st_nlink == 1)
            and (mode is None or stat.S_IMODE(info.st_mode) == mode), "untrusted-custody-path")


def vault_locator(path=LOCATOR):
    trusted_path(path, mode=0o600)
    raw = path.read_bytes()
    require(len(raw) <= 256, "vault-locator-unverified")
    try:
        value = raw.decode("ascii").strip()
    except UnicodeError:
        raise SnapshotBlocked("vault-locator-unverified") from None
    require(VAULT.fullmatch(value), "vault-locator-unverified")
    return value


def trusted_sdk():
    # The existing reviewed OCI venv is installed by the root operator.
    # Its Python symlink may resolve into the system Python; validate both
    # the venv parents and the real executable, rather than accepting a path
    # selected by the request or ambient environment.
    trusted_path(OCI_PYTHON.parent, directory=True)
    trusted_path(OCI_PYTHON.parent.parent, directory=True)
    trusted_path(OCI_PYTHON.parent.parent / "pyvenv.cfg")
    if OCI_PYTHON.is_symlink():
        require(OCI_PYTHON.lstat().st_uid == 0, "untrusted-custody-path")
    trusted_path(OCI_PYTHON.resolve(strict=True))


def parse_bundle(raw):
    def unique(rows):
        value = {}
        for key, item in rows:
            require(key not in value, "runtime-bundle-invalid")
            value[key] = item
        return value
    require(isinstance(raw, str) and 0 < len(raw) <= MAX_BUNDLE, "runtime-bundle-invalid")
    try:
        decoded = base64.b64decode(raw, validate=True)
        require(len(decoded) <= MAX_BUNDLE, "runtime-bundle-invalid")
        value = json.loads(decoded.decode("utf-8"), object_pairs_hook=unique)
        require(isinstance(value, dict), "runtime-bundle-invalid")
        return value
    except (ValueError, UnicodeError):
        raise SnapshotBlocked("runtime-bundle-invalid") from None


def read_bundle(project, root, *, locator=vault_locator, sdk=trusted_sdk, runner=subprocess.run):
    spec = backend.target(project, root)
    name = spec["vault_secret"]
    require(SECRET.fullmatch(name) and name == spec["service"] + "-runtime-env", "runtime-bundle-invalid")
    vault_id = locator()
    require(VAULT.fullmatch(vault_id or ""), "vault-locator-unverified")
    sdk()
    try:
        result = runner([str(OCI_PYTHON), "-I", "-c", OCI_READER],
                        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
                             "SHADOWOPS_SECRET_NAME": name, "SHADOWOPS_VAULT_ID": vault_id},
                        capture_output=True, text=True, timeout=60)
        require(result.returncode == 0, "runtime-bundle-unavailable")
        bundle = parse_bundle(result.stdout)
        backend.runtime_env(project, bundle, root=root)
        return bundle
    except Exception:
        # Never echo OCI output, URI, username, credential or locator.
        raise SnapshotBlocked("runtime-bundle-unverified") from None


def read_bound_bundle(project, root, *, locator=vault_locator, sdk=trusted_sdk, runner=subprocess.run,
                      runtime=read_bundle, guard=trusted_path):
    """Require exact active registered Identity proof before first runtime.

    The root-only installed reader independently verifies Vault/live config;
    compare only the selected proof privately to the fixed runtime bundle.
    No account data or credential output and no Identity mutation.
    """
    if backend.target(project, root)["profile"] == backend.SAVE_PROFILE:
        # No Identity proof to bind: read_bundle already validates the exact
        # project, database, save credential and tunnel token contract.
        return runtime(project,root,locator=locator,sdk=sdk,runner=runner)
    require(project == "tactics-of-matthias", "runtime-identity-binding-unverified")
    operator=Path("/usr/local/sbin/shadowops-identity-atlas-project")
    try:
        value=runtime(project,root,locator=locator,sdk=sdk,runner=runner)
        vault=locator()
        require(VAULT.fullmatch(vault),"runtime-identity-binding-unverified")
        guard(operator,mode=0o700)
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","HOME":"/root"}
        def active():
            result=runner([str(operator),"verify-registered-readers",project,vault],env=env,
                          capture_output=True,text=True,timeout=180)
            line=result.stdout.strip()
            require(result.returncode==0 and not result.stderr.strip() and re.fullmatch(
                r"REGISTERED_READERS_LOCAL_VERIFIED project=tactics-of-matthias reader_sha=[a-f0-9]{40} files=[1-9][0-9]{0,2} source_sha=[a-f0-9]{40} digest=sha256:[a-f0-9]{64} custody=present active=true", line),
                "runtime-identity-binding-unverified")
            return line
        prior=active()
        sdk()
        reply=runner([str(OCI_PYTHON),"-I","-c",OCI_READER], env={**env,
            "SHADOWOPS_SECRET_NAME":"identity-staging-operator-bundle","SHADOWOPS_VAULT_ID":vault},
            capture_output=True,text=True,timeout=60)
        require(reply.returncode==0,"runtime-identity-binding-unverified")
        proof=parse_bundle(reply.stdout).get("consumers",{}).get("tactics")
        require(isinstance(proof,str) and hmac.compare_digest(proof,value["identity_service_proof"])
                and active()==prior,"runtime-identity-binding-unverified")
        return value
    except Exception:
        raise SnapshotBlocked("runtime-identity-binding-unverified") from None


def pull_exact(spec, source_sha, digest, api_image, tunnel_image, *, runner=host.docker):
    require(backend.SHA.fullmatch(source_sha or "") and backend.DIGEST.fullmatch(digest or "")
            and api_image == spec["image"] + "@" + digest
            and tunnel_image == backend.TUNNEL_IMAGE, "unreviewed-image-pull")
    for image in (api_image, tunnel_image):
        try:
            result = runner(["docker", "pull", "--platform", "linux/arm64", image],
                            capture_output=True, text=True, timeout=300)
            require(result.returncode == 0, "image-pull-unverified")
            # Only inspect fixed metadata, never container/image environment.
            fmt = '{{json .Os}} {{json .Architecture}}'
            if image == api_image:
                fmt += ' {{json .Config.User}} {{json (index .Config.Labels "org.opencontainers.image.revision")}}'
            raw = host.output(runner, ["docker", "image", "inspect", "--format", fmt, image])
            decoder = json.JSONDecoder()
            parts = []
            remaining = raw.strip()
            for _ in range(4 if image == api_image else 2):
                value, limit = decoder.raw_decode(remaining)
                parts.append(value)
                remaining = remaining[limit:].lstrip()
            require(not remaining and parts[:2] == ["linux", "arm64"], "image-platform-unverified")
            if image == api_image:
                require(parts[2:] == ["65532:65532", source_sha], "image-source-unverified")
        except Exception:
            raise SnapshotBlocked("image-pull-unverified") from None
