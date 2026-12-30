"""Fixed root-side backup bundle reader, not a backup or mutation entrypoint."""
from __future__ import annotations

import hmac
import re

import a1_registered_backup_bundle as b
import a1_component_package as pkg
import project_registered_backend as backend
import project_registered_backend_host_custody as host

# No raw provider error, URI or secret may leave the root-side reader.
HTTP=(400,401,403,404,409,422,429,500,502,503,504)
READ_PHASES=("runtime-before-read","backup-read","runtime-after-read")
PHASES=frozenset({"scope","vault-locator","instance-client","runtime-before-validate",
    "backup-bind","runtime-after-validate","runtime-recheck",*READ_PHASES} |
    {f"{phase}-http-{status}" for phase in READ_PHASES for status in HTTP})

# Shared classification alphabet, imports no database or provider SDK.
READER_PHASES=frozenset({"unverified","verified","mongo-connect-or-role","mongo-authentication",
    "mongo-role","mongo-scope","mongo-scope-broad","mongo-scope-denial-unverified","mongo-effective-privileges-unverified","mongo-effective-privileges-broad"}) | PHASES | frozenset(f"mongo-denial-{c}-{n}-{s}" for c in ("2","18","26","50","59","73","8000","other","missing")
    for n in ("atlas","unauthorized","other","missing") for s in ("namespace","command","auth-other","other","missing"))


class ReadBlocked(pkg.Blocked):
    def __init__(self,phase):
        super().__init__("registered-backup-custody-unverified")
        self.phase=phase if phase in PHASES else "scope"


def instance_client():
    # The registered launcher has already verified the dedicated immutable
    # dependency tree. No dependency on a legacy wrapper's Python venv.
    import oci
    b.require(oci.__version__=="2.185.2")
    signer=oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
    b.require(signer.region=="eu-frankfurt-1")
    return oci.secrets.SecretsClient({"region":"eu-frankfurt-1"},signer=signer,
        timeout=(5,20),retry_strategy=oci.retry.NoneRetryStrategy())


def read_private(project, root, *, locator=host.vault_locator, factory=instance_client):
    # Fixed registered staging mapping only; no caller-provided secret name,
    # Vault ID, SDK configuration, public receipt, or separate credentials.
    phase="scope"
    try:
        name=b.secret_name(project,root)
        spec=backend.target(project,root)
        runtime_name=spec["vault_secret"]
        b.require(host.SECRET.fullmatch(runtime_name) and runtime_name==spec["service"]+"-runtime-env")
        phase="vault-locator"
        vault=locator()
        b.require(isinstance(vault,str) and host.VAULT.fullmatch(vault))
        phase="instance-client"
        client=factory()
        def fetch(secret_name):
            response=client.get_secret_bundle_by_name(secret_name=secret_name,vault_id=vault,stage="CURRENT")
            b.require(response.status==200 and isinstance(response.data.secret_id,str)
                and re.fullmatch(r"ocid1\.vaultsecret\.oc1\.[A-Za-z0-9._-]{10,200}",response.data.secret_id))
            return response.data.secret_bundle_content.content
        phase="runtime-before-read"
        raw=fetch(runtime_name)
        phase="runtime-before-validate"
        before=host.parse_bundle(raw)
        backend.runtime_env(project,before,root=root)
        phase="backup-read"
        raw=fetch(name)
        phase="backup-bind"
        bundle=host.parse_bundle(raw)
        private=b.bind_runtime(project,root,bundle,before["mongo_uri"])
        phase="runtime-after-read"
        raw=fetch(runtime_name)
        phase="runtime-after-validate"
        after=host.parse_bundle(raw)
        backend.runtime_env(project,after,root=root)
        phase="runtime-recheck"
        b.require(hmac.compare_digest(before["mongo_uri"],after["mongo_uri"]) and locator()==vault)
        return private
    except Exception as exc:
        status=getattr(exc,"status",None)
        if phase in READ_PHASES and type(status) is int and status in HTTP:phase+=f"-http-{status}"
        raise ReadBlocked(phase) from None
