"""Fixed root-side backup bundle reader, not a backup or mutation entrypoint."""
from __future__ import annotations

import subprocess

import a1_registered_backup_bundle as b
import a1_component_package as pkg
import project_registered_backend_host_custody as host


def read_private(project, root, *, locator=host.vault_locator, sdk=host.trusted_sdk,
                 runner=subprocess.run, runtime=host.read_bundle):
    # All secret selection derives solely from the fixed registered staging
    # mapping. The existing instance principal reads, never writes.
    try:
        name = b.secret_name(project, root)
        vault = locator()
        b.require(isinstance(vault, str) and host.VAULT.fullmatch(vault))
        before = runtime(project, root, locator=locator, sdk=sdk, runner=runner)
        sdk()
        result = runner([str(host.OCI_PYTHON), "-I", "-c", host.OCI_READER],
                        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root",
                             "SHADOWOPS_SECRET_NAME": name, "SHADOWOPS_VAULT_ID": vault},
                        capture_output=True, text=True, timeout=60)
        b.require(result.returncode == 0)
        bundle = host.parse_bundle(result.stdout)
        private = b.bind_runtime(project, root, bundle, before["mongo_uri"])
        after = runtime(project, root, locator=locator, sdk=sdk, runner=runner)
        import hmac
        b.require(hmac.compare_digest(before["mongo_uri"], after["mongo_uri"])
                  and locator() == vault)
        return private  # private tuple (read-only URI, independent AES key)
    except Exception:
        raise pkg.Blocked("registered-backup-custody-unverified") from None
